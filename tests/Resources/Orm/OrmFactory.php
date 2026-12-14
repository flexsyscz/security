<?php declare(strict_types=1);

namespace Tests\Resources\Orm;

use Nette\Caching\Cache;
use Nette\Caching\Storages\DevNullStorage;
use Nextras\Orm\Model\Model;
use Nextras\Orm\Model\SimpleModelFactory;
use Nextras\Orm\TestHelper\TestMapper;


/**
 * In-memory ORM model for the tests.
 */
final class OrmFactory
{
	public static function create(): Model
	{
		$cache = new Cache(new DevNullStorage);
		return (new SimpleModelFactory($cache, [
			'users' => new AppUsersRepository(new TestMapper),
			'notes' => new NotesRepository(new TestMapper),
			'legacyNotes' => new LegacyNotesRepository(new TestMapper),
			'plainNotes' => new PlainNotesRepository(new TestMapper),
		]))->create();
	}
}
