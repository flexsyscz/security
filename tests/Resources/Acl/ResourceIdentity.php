<?php declare(strict_types=1);

namespace Tests\Resources\Acl;


trait ResourceIdentity
{
	public function getResourceId(): string
	{
		return static::class;
	}
}
