<?php declare(strict_types=1);

namespace Flexsyscz\Security\Authorizator;

use Nette;
use ReflectionClass;


class Permission extends Nette\Security\Permission
{
	/**
	 * Adds all instantiable classes from $appDir implementing Nette\Security\Resource as resources.
	 */
	protected function loadResources(string $appDir, string $tempDir): self
	{
		$loader = new Nette\Loaders\RobotLoader;
		$loader->addDirectory($appDir)
			->setTempDirectory($tempDir)
			->setAutoRefresh(false)
			->register();

		foreach (array_keys($loader->getIndexedClasses()) as $className) {
			if (
				is_subclass_of($className, Nette\Security\Resource::class)
				&& !(new ReflectionClass($className))->isAbstract()
				&& !interface_exists($className)
				&& !$this->hasResource($className)
			) {
				$this->addResource($className);
			}
		}

		return $this;
	}
}
